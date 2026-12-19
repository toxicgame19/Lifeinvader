(() => {
'use strict';
const $ = (s, r = document) => r.querySelector(s), root = $('#root'), modalRoot = $('#modalRoot');
const ls = { get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } }, set(k, v) { try { localStorage.setItem(k, v); } catch {} } };

let me = null, needsSetup = false;
let theme = ls.get('li-theme', 'light'), accent = ls.get('li-accent', '#d62828');
let feed = { posts: [], hasMore: false, q: '', user: null, seq: 0, loading: false };
let pendingBlob = null, pendingUrl = '';
let adminTab = 'users', adminUsersList = [], adminInvitesList = [];
const openComments = new Set(), commentsCache = new Map();

// ------------------------------------------------------------ helpers
function esc(s = '') { return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function toast(msg) { $('#toastRoot').innerHTML = `<div class="toast">${esc(msg)}</div>`; clearTimeout(toast.t); toast.t = setTimeout(() => $('#toastRoot').innerHTML = '', 2800); }
function setTheme() {
  document.documentElement.dataset.theme = theme;
  const st = document.documentElement.style;
  st.setProperty('--accent', accent); st.setProperty('--accent-dark', accent); st.setProperty('--accent-soft', accent + '1c');
}
const VBADGE = '<svg class="vbadge" viewBox="0 0 24 24" role="img" aria-label="Verified"><title>Verified</title><rect x="4.5" y="4.5" width="15" height="15" rx="3.5" fill="#1d9bf0"/><rect x="4.5" y="4.5" width="15" height="15" rx="3.5" fill="#1d9bf0" transform="rotate(45 12 12)"/><path d="M8.2 12.4l2.7 2.7 5-5.4" fill="none" stroke="#fff" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const nameHtml = u => esc(u.name) + (u.verified ? VBADGE : '');
function avatar(u, cls = '') { return `<div class="avatar ${cls}">${u?.avatar ? `<img src="/api/img/${esc(u.avatar)}" alt="">` : esc((u?.name || '?').slice(0, 1).toUpperCase())}</div>`; }
function date(t) { return new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); }
function dshort(t) { return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); }

async function api(path, { method = 'GET', body, raw } = {}) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (raw) { opts.body = raw; opts.headers['content-type'] = 'image/jpeg'; }
  else if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers['content-type'] = 'application/json'; }
  let res;
  try { res = await fetch('/api' + path, opts); } catch { throw new Error('Network error. Check your connection and try again.'); }
  let data = null;
  try { data = await res.json(); } catch {}
  if (res.status === 401 && me && path !== '/login') {
    me = null; clearPending(); showAuth('login', 'Please log in again.');
    throw new Error('Please log in again.');
  }
  if (!res.ok) throw new Error(data?.error || 'Something went wrong.');
  return data;
}

function loadImage(file) {
  return new Promise((res, rej) => {
    const url = URL.createObjectURL(file), img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); res(img); };
    img.onerror = () => { URL.revokeObjectURL(url); rej(new Error('Could not read that image.')); };
    img.src = url;
  });
}
async function resizeToBlob(file, steps = [[1200, .78], [1000, .65], [800, .55]], limit = 650000) {
  const img = await loadImage(file);
  let blob = null;
  for (const [max, q] of steps) {
    const scale = Math.min(1, max / Math.max(img.width, img.height));
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(img.width * scale)); c.height = Math.max(1, Math.round(img.height * scale));
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height); ctx.drawImage(img, 0, 0, c.width, c.height);
    blob = await new Promise(r => c.toBlob(r, 'image/jpeg', q));
    if (blob && blob.size <= limit) return blob;
  }
  throw new Error('That image is too detailed to compress. Try a different photo.');
}
function clearPending() { if (pendingUrl) URL.revokeObjectURL(pendingUrl); pendingBlob = null; pendingUrl = ''; }

// ------------------------------------------------------------ auth
function showAuth(mode = 'login', error = '') {
  $('#topActions').hidden = true;
  const su = mode === 'signup';
  root.innerHTML = `<section class="auth-screen"><div class="card auth-card"><div class="brand"><div class="brand-mark">L</div><span><b>Life</b>invader</span></div><h1>${su ? 'Create your account' : 'Welcome back'}</h1><p class="sub">${su ? 'Lifeinvader is invite-only. Enter the code you were given.' : 'Log in to continue to Lifeinvader.'}</p><form id="authForm">${su ? `<div class="field"><label>Display name</label><input id="authName" maxlength="40" required></div><div class="field"><label>Username</label><input id="authUsername" maxlength="15" pattern="[A-Za-z0-9_]{3,15}" required></div>` : ''}<div class="field"><label>Email</label><input id="authEmail" type="email" required maxlength="120" autocomplete="email"></div><div class="field"><label>Password</label><input id="authPassword" type="password" minlength="8" maxlength="200" required autocomplete="${su ? 'new-password' : 'current-password'}"></div>${su ? `<div class="field"><label>Invite code</label><input id="authCode" maxlength="80" required autocomplete="off" placeholder="XXXXX-XXXXX"></div>${needsSetup ? '<div class="notice">First-time setup: no admin exists yet. Enter your <b>ADMIN_SETUP_KEY</b> as the invite code to create the admin account.</div>' : ''}` : ''}<p class="error" id="authError" ${error ? '' : 'hidden'}>${esc(error)}</p><button class="btn primary" style="width:100%" type="submit" id="authSubmit">${su ? 'Create account' : 'Log in'}</button></form><p class="switch-auth">${su ? 'Already have an account?' : 'Have an invite code?'} <button class="text-btn" id="switchAuth">${su ? 'Log in' : 'Create account'}</button></p></div></section>`;
  $('#switchAuth').onclick = () => showAuth(su ? 'login' : 'signup');
  $('#authForm').onsubmit = async e => {
    e.preventDefault();
    const btn = $('#authSubmit'), err = $('#authError');
    const body = { email: $('#authEmail').value.trim(), password: $('#authPassword').value };
    if (su) { body.name = $('#authName').value.trim(); body.username = $('#authUsername').value.trim(); body.code = $('#authCode').value.trim(); }
    btn.disabled = true; err.hidden = true;
    try {
      const d = await api(su ? '/signup' : '/login', { method: 'POST', body });
      me = d.user; needsSetup = false;
      if (location.hash && location.hash !== '#/') location.hash = '#/'; else route();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; btn.disabled = false; }
  };
}

function header() {
  $('#topActions').hidden = !me;
  if (!me) return;
  $('#topName').innerHTML = nameHtml(me);
  $('#topAvatar').innerHTML = me.avatar ? `<img src="/api/img/${esc(me.avatar)}" alt="">` : esc(me.name[0].toUpperCase());
  $('#adminLink').hidden = me.role !== 'admin';
}

// ------------------------------------------------------------ routing
function route() {
  if (!me) { showAuth('login'); return; }
  header(); setTheme(); closeModal();
  const h = location.hash.replace(/^#/, '') || '/';
  if (h === '/admin') { if (me.role === 'admin') renderAdmin(); else location.hash = '#/'; return; }
  if (h.startsWith('/u/')) { renderProfile(decodeURIComponent(h.slice(3))); return; }
  renderFeed();
}
window.addEventListener('hashchange', () => { if (me) route(); });
function closeModal() { modalRoot.innerHTML = ''; }

// ------------------------------------------------------------ posts
function commentHtml(c) {
  const canDel = c.author.id === me.id || me.role === 'admin';
  return `<div class="comment" data-comment="${esc(c.id)}">${avatar(c.author, 'sm')}<div class="comment-content"><div class="comment-head"><b>${nameHtml(c.author)}</b>${canDel ? '<button class="comment-del" data-del-comment title="Delete comment">×</button>' : ''}</div><p>${esc(c.text)}</p></div></div>`;
}
function postCard(p) {
  const a = p.author, canDel = a.id === me.id || me.role === 'admin', open = openComments.has(p.id), cs = commentsCache.get(p.id);
  return `<article class="card post" data-post="${esc(p.id)}"><div class="post-head">${avatar(a, 'sm')}<div class="post-meta"><a class="post-author" href="#/u/${esc(a.id)}">${nameHtml(a)}</a><div class="post-time">@${esc(a.username)} · ${date(p.created)}</div></div>${canDel ? `<button class="icon-btn post-delete" data-delete title="${a.id === me.id ? 'Delete post' : 'Delete post (admin)'}">⋯</button>` : ''}</div>${p.text ? `<div class="post-body">${esc(p.text)}</div>` : ''}${p.image ? `<img class="post-image" src="/api/img/${esc(p.image)}" alt="Post image" loading="lazy">` : ''}<div class="post-actions"><button class="action ${p.myVote === 1 ? 'active' : ''}" data-vote="1">▲ ${p.up}</button><button class="action ${p.myVote === -1 ? 'active' : ''}" data-vote="-1">▼ ${p.down}</button><button class="action" data-comments>Comments (${p.commentCount})</button></div><div class="comments" ${open ? '' : 'hidden'}><div class="comment-list">${cs ? cs.map(commentHtml).join('') : '<p class="muted small">Loading…</p>'}</div><form class="comment-form"><input maxlength="400" placeholder="Write a comment…" required><button class="btn primary">Send</button></form></div></article>`;
}
function replacePost(p) {
  const el = $(`[data-post="${CSS.escape(p.id)}"]`);
  if (el) el.outerHTML = postCard(p);
}
function renderPosts() {
  const box = $('#feedPosts');
  if (!box) return;
  box.innerHTML = feed.posts.length
    ? feed.posts.map(postCard).join('') + (feed.hasMore ? '<div class="loadmore"><button class="btn outline" data-more>Load more</button></div>' : '')
    : `<div class="card empty"><div class="symbol">✦</div><h3>${feed.q ? 'No matches' : 'No posts yet'}</h3><p class="muted small">${feed.q ? 'Try a different search.' : 'Be the first to share something.'}</p></div>`;
}
async function loadPosts(reset = true) {
  const seq = ++feed.seq, p = new URLSearchParams();
  if (feed.q) p.set('q', feed.q);
  if (feed.user) p.set('user', feed.user);
  if (!reset && feed.posts.length) p.set('before', feed.posts[feed.posts.length - 1].created);
  try {
    const d = await api('/posts?' + p);
    if (seq !== feed.seq) return;
    feed.posts = reset ? d.posts : feed.posts.concat(d.posts);
    feed.hasMore = d.hasMore;
  } catch (e) { if (seq === feed.seq) toast(e.message); }
  if (seq === feed.seq) renderPosts();
}
function bindPostEvents(box) {
  box.onclick = async e => {
    if (e.target.closest('[data-more]')) { e.target.disabled = true; await loadPosts(false); return; }
    const el = e.target.closest('[data-post]');
    if (!el) return;
    const p = feed.posts.find(x => x.id === el.dataset.post);
    if (!p) return;
    const v = e.target.closest('[data-vote]');
    if (v) {
      const want = parseInt(v.dataset.vote, 10), value = p.myVote === want ? 0 : want;
      try { const d = await api(`/posts/${p.id}/vote`, { method: 'POST', body: { value } }); Object.assign(p, { up: d.up, down: d.down, myVote: d.myVote }); replacePost(p); }
      catch (ex) { toast(ex.message); }
      return;
    }
    if (e.target.closest('[data-comments]')) {
      if (openComments.has(p.id)) { openComments.delete(p.id); replacePost(p); return; }
      openComments.add(p.id); replacePost(p);
      try { const d = await api(`/posts/${p.id}/comments`); commentsCache.set(p.id, d.comments); p.commentCount = d.comments.length; replacePost(p); }
      catch (ex) { toast(ex.message); }
      return;
    }
    if (e.target.closest('[data-delete]')) {
      if (!confirm(p.author.id === me.id ? 'Delete this post?' : `Delete this post by @${p.author.username}?`)) return;
      try { await api(`/posts/${p.id}`, { method: 'DELETE' }); feed.posts = feed.posts.filter(x => x.id !== p.id); renderPosts(); toast('Post deleted.'); }
      catch (ex) { toast(ex.message); }
      return;
    }
    const dc = e.target.closest('[data-del-comment]');
    if (dc) {
      const cid = dc.closest('[data-comment]').dataset.comment;
      if (!confirm('Delete this comment?')) return;
      try {
        await api(`/comments/${cid}`, { method: 'DELETE' });
        commentsCache.set(p.id, (commentsCache.get(p.id) || []).filter(c => c.id !== cid));
        p.commentCount = commentsCache.get(p.id).length; replacePost(p);
      } catch (ex) { toast(ex.message); }
    }
  };
  box.onsubmit = async e => {
    e.preventDefault();
    const el = e.target.closest('[data-post]');
    const p = el && feed.posts.find(x => x.id === el.dataset.post);
    if (!p) return;
    const input = e.target.querySelector('input'), text = input.value.trim();
    if (!text) return;
    e.target.querySelector('button').disabled = true;
    try {
      const d = await api(`/posts/${p.id}/comments`, { method: 'POST', body: { text } });
      const list = commentsCache.get(p.id) || [];
      list.push(d.comment); commentsCache.set(p.id, list); p.commentCount = list.length;
      replacePost(p);
      $(`[data-post="${CSS.escape(p.id)}"] .comment-form input`)?.focus();
    } catch (ex) { toast(ex.message); e.target.querySelector('button').disabled = false; }
  };
}

// ------------------------------------------------------------ feed page
function renderFeed() {
  feed.user = null; feed.q = ''; feed.posts = []; feed.hasMore = false;
  root.innerHTML = `<div class="wrap"><div class="grid"><aside class="left-col stack"><div class="card profile-card"><div class="cover"></div>${avatar(me)}<div class="profile-info"><h2>${nameHtml(me)}</h2><div class="handle">@${esc(me.username)}</div>${me.bio ? `<p class="bio">${esc(me.bio)}</p>` : ''}<div class="stats"><div><b id="myPosts">–</b><span>Posts</span></div><div><b id="myLikes">–</b><span>Likes</span></div></div><a class="btn outline" href="#/u/${esc(me.id)}">My profile</a></div></div><div class="card widget"><h3>Navigation</h3><a class="btn secondary" style="width:100%;margin-bottom:8px" href="#/">Home feed</a><button class="btn secondary" style="width:100%" id="settingsNav">Settings</button></div></aside><section class="stack"><div class="card composer"><div class="compose-row">${avatar(me)}<textarea id="postText" maxlength="1000" placeholder="What's happening?"></textarea></div><div class="preview" id="imagePreview" hidden></div><div class="compose-actions"><label class="btn secondary" for="postImage">＋ Photo</label><input class="hidden-file" id="postImage" type="file" accept="image/png,image/jpeg,image/webp"><span class="counter" id="postCount">0/1000</span><button class="btn primary" id="publishPost">Post</button></div></div><input class="search" id="feedSearch" placeholder="Search posts or usernames…"><div id="feedPosts" class="stack"><p class="muted small" style="text-align:center">Loading…</p></div></section><aside class="right-col stack"><div class="card widget"><h3>About Lifeinvader</h3><p class="muted small">A private place to share updates, photos and comments.</p></div><div class="card widget"><h3>Community</h3><div class="trend"><span>Members</span><b id="statMembers">–</b></div><div class="trend"><span>Posts</span><b id="statPosts">–</b></div></div></aside></div></div>`;
  $('#settingsNav').onclick = openSettings;
  $('#postText').oninput = e => $('#postCount').textContent = e.target.value.length + '/1000';
  $('#postImage').onchange = async e => {
    const f = e.target.files[0]; e.target.value = '';
    if (!f) return;
    if (!/^image\//.test(f.type)) return toast('Choose an image file.');
    if (f.size > 15e6) return toast('Image must be 15 MB or smaller.');
    try { clearPending(); pendingBlob = await resizeToBlob(f); pendingUrl = URL.createObjectURL(pendingBlob); updatePreview(); }
    catch (ex) { toast(ex.message); }
  };
  $('#publishPost').onclick = publishPost;
  let t; $('#feedSearch').oninput = e => { clearTimeout(t); const v = e.target.value.trim(); t = setTimeout(() => { feed.q = v; loadPosts(true); }, 250); };
  bindPostEvents($('#feedPosts'));
  loadPosts(true);
  api(`/users/${me.id}`).then(d => { const a = $('#myPosts'); if (a) { a.textContent = d.stats.posts; $('#myLikes').textContent = d.stats.likes; } }).catch(() => {});
  api('/stats').then(d => { const a = $('#statMembers'); if (a) { a.textContent = d.members; $('#statPosts').textContent = d.posts; } }).catch(() => {});
  updatePreview();
}
function updatePreview() {
  const box = $('#imagePreview');
  if (!box) return;
  box.hidden = !pendingBlob;
  box.innerHTML = pendingBlob ? `<img src="${pendingUrl}" alt=""><button id="removeImage" type="button" title="Remove photo">×</button>` : '';
  if (pendingBlob) $('#removeImage').onclick = () => { clearPending(); updatePreview(); };
}
async function publishPost() {
  const btn = $('#publishPost'), text = $('#postText').value.trim();
  if (!text && !pendingBlob) return toast('Write something or attach a photo.');
  btn.disabled = true;
  try {
    let image = null;
    if (pendingBlob) image = (await api('/upload', { method: 'POST', raw: pendingBlob })).id;
    await api('/posts', { method: 'POST', body: { text, image } });
    $('#postText').value = ''; $('#postCount').textContent = '0/1000'; clearPending(); updatePreview();
    $('#feedSearch').value = ''; feed.q = '';
    await loadPosts(true); toast('Posted.');
  } catch (ex) { toast(ex.message); }
  finally { btn.disabled = false; }
}

// ------------------------------------------------------------ profile page
async function renderProfile(id) {
  feed.user = id; feed.q = ''; feed.posts = []; feed.hasMore = false;
  root.innerHTML = '<div class="wrap"><p class="muted" style="text-align:center">Loading…</p></div>';
  let d;
  try { d = await api('/users/' + encodeURIComponent(id)); }
  catch (e) {
    if (!me) return;
    root.innerHTML = `<div class="wrap"><div class="card empty"><h3>${esc(e.message)}</h3><p><a class="btn outline" href="#/">← Back to feed</a></p></div></div>`; return;
  }
  if (feed.user !== id) return;
  const u = d.user, s = d.stats, self = u.id === me.id;
  root.innerHTML = `<div class="wrap"><div class="stack" style="max-width:760px;margin:auto"><div class="card profile-hero"><div class="profile-cover"></div><div class="profile-hero-body">${avatar(u, 'lg')}<h1>${nameHtml(u)}${u.role === 'admin' ? '<span class="pill">Admin</span>' : ''}${u.banned ? '<span class="pill danger">Banned</span>' : ''}</h1><div class="handle">@${esc(u.username)}</div>${u.bio ? `<p class="bio">${esc(u.bio)}</p>` : ''}<div class="stats"><div><b>${s.posts}</b><span>Posts</span></div><div><b>${s.likes}</b><span>Likes</span></div><div><b>${new Date(u.created).toLocaleDateString(undefined, { month: 'short', year: 'numeric' })}</b><span>Joined</span></div></div>${self ? '<button class="btn primary" id="editProfile">Edit profile</button> ' : ''}<a class="btn outline" href="#/">← Back to feed</a></div></div><div id="feedPosts" class="stack"></div></div></div>`;
  if (self) $('#editProfile').onclick = openEditProfile;
  bindPostEvents($('#feedPosts'));
  loadPosts(true);
}
function openEditProfile() {
  modalRoot.innerHTML = `<div class="modal-backdrop" id="editBackdrop"><div class="card modal"><div class="modal-head"><h2>Edit profile</h2><button class="icon-btn" id="closeEdit">×</button></div><form id="profileForm"><div class="field"><label>Display name</label><input id="editName" maxlength="40" required value="${esc(me.name)}"></div><div class="field"><label>Username</label><input id="editUsername" maxlength="15" pattern="[A-Za-z0-9_]{3,15}" required value="${esc(me.username)}"></div><div class="field"><label>Bio</label><textarea id="editBio" maxlength="160">${esc(me.bio || '')}</textarea></div><div class="field"><label>Profile picture</label><input type="file" id="editAvatar" accept="image/png,image/jpeg,image/webp"></div>${me.avatar ? '<label class="checkbox"><input type="checkbox" id="removeAvatar"> Remove current photo</label>' : ''}<p class="error" id="profileError" hidden></p><div class="modal-foot"><button class="btn outline" type="button" id="cancelEdit">Cancel</button><button class="btn primary" id="saveProfile">Save changes</button></div></form></div></div>`;
  $('#closeEdit').onclick = closeModal; $('#cancelEdit').onclick = closeModal;
  $('#editBackdrop').onclick = e => { if (e.target.id === 'editBackdrop') closeModal(); };
  $('#profileForm').onsubmit = async e => {
    e.preventDefault();
    const err = $('#profileError'), btn = $('#saveProfile'), file = $('#editAvatar').files[0];
    err.hidden = true; btn.disabled = true;
    try {
      const body = { name: $('#editName').value.trim(), username: $('#editUsername').value.trim(), bio: $('#editBio').value.trim() };
      if (file) {
        if (!/^image\//.test(file.type)) throw new Error('Choose an image file.');
        const blob = await resizeToBlob(file, [[256, .8]], 150000);
        body.avatar = (await api('/upload', { method: 'POST', raw: blob })).id;
      } else if ($('#removeAvatar')?.checked) body.avatar = null;
      me = (await api('/me', { method: 'PATCH', body })).user;
      closeModal(); header(); route(); toast('Profile updated.');
    } catch (ex) { err.textContent = ex.message; err.hidden = false; btn.disabled = false; }
  };
}

// ------------------------------------------------------------ settings
function openSettings() {
  modalRoot.innerHTML = `<div class="modal-backdrop" id="settingsBackdrop"><div class="card modal"><div class="modal-head"><h2>Settings</h2><button class="icon-btn" id="closeSettings">×</button></div><div class="field"><label>Appearance</label><div style="display:flex;gap:8px"><button class="btn ${theme === 'light' ? 'primary' : 'outline'}" id="lightTheme">Light</button><button class="btn ${theme === 'dark' ? 'primary' : 'outline'}" id="darkTheme">Dark</button></div></div><div class="field"><label>Accent color</label><div style="display:flex;gap:10px;flex-wrap:wrap">${['#d62828', '#2563eb', '#16a34a', '#7c3aed', '#ea580c', '#0d9488'].map(c => `<button type="button" data-accent="${c}" title="${c}" style="width:30px;height:30px;border-radius:50%;border:2px solid ${accent === c ? 'var(--text)' : 'transparent'};background:${c}"></button>`).join('')}</div></div><form id="pwForm"><div class="field"><label>Change password</label><input id="pwCurrent" type="password" placeholder="Current password" autocomplete="current-password" required></div><div class="field"><input id="pwNext" type="password" placeholder="New password (min 8 characters)" minlength="8" autocomplete="new-password" required></div><p class="error" id="pwError" hidden></p><button class="btn secondary" id="pwSave">Update password</button></form><hr style="border:0;border-top:1px solid var(--line);margin:18px 0"><div class="field" style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn outline" id="exportData">Export my data (JSON)</button><button class="btn danger" id="deleteAccount">Delete my account</button></div><div class="modal-foot"><button class="btn primary" id="doneSettings">Done</button></div></div></div>`;
  $('#closeSettings').onclick = closeModal; $('#doneSettings').onclick = closeModal;
  $('#settingsBackdrop').onclick = e => { if (e.target.id === 'settingsBackdrop') closeModal(); };
  $('#lightTheme').onclick = () => { theme = 'light'; ls.set('li-theme', theme); setTheme(); openSettings(); };
  $('#darkTheme').onclick = () => { theme = 'dark'; ls.set('li-theme', theme); setTheme(); openSettings(); };
  modalRoot.querySelectorAll('[data-accent]').forEach(b => b.onclick = () => { accent = b.dataset.accent; ls.set('li-accent', accent); setTheme(); openSettings(); });
  $('#pwForm').onsubmit = async e => {
    e.preventDefault();
    const err = $('#pwError'); err.hidden = true; $('#pwSave').disabled = true;
    try { await api('/me/password', { method: 'POST', body: { current: $('#pwCurrent').value, next: $('#pwNext').value } }); $('#pwForm').reset(); toast('Password updated.'); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
    $('#pwSave').disabled = false;
  };
  $('#exportData').onclick = async () => {
    try {
      const d = await api('/me/export');
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([JSON.stringify(d, null, 2)], { type: 'application/json' }));
      a.download = 'lifeinvader-export.json'; a.click(); URL.revokeObjectURL(a.href);
    } catch (ex) { toast(ex.message); }
  };
  $('#deleteAccount').onclick = async () => {
    const pw = prompt('This permanently deletes your account, posts and comments.\nEnter your password to confirm:');
    if (pw === null) return;
    try { await api('/me', { method: 'DELETE', body: { password: pw } }); me = null; closeModal(); showAuth('login'); toast('Account deleted.'); }
    catch (ex) { toast(ex.message); }
  };
}

// ------------------------------------------------------------ admin panel
function renderAdmin() {
  root.innerHTML = `<div class="wrap"><div class="admin-wrap stack"><div class="card widget"><h3>Admin panel</h3><div class="admin-stats" id="adminStats"></div></div><div class="tabs"><button class="tab" data-tab="users">Users</button><button class="tab" data-tab="invites">Invite codes</button><button class="tab" data-tab="settings">Settings</button></div><div id="adminBody" class="stack"></div></div></div>`;
  root.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { adminTab = b.dataset.tab; showAdminTab(); });
  showAdminTab();
}
async function loadOverview() {
  try {
    const d = await api('/admin/overview'), c = d.counts, box = $('#adminStats');
    if (!box) return d;
    box.innerHTML = [['Members', `${c.users} / ${d.settings.max_users}`], ['Verified', c.verified], ['Banned', c.banned], ['Posts', c.posts], ['Comments', c.comments]].map(([l, v]) => `<div class="card admin-stat"><b>${v}</b><span>${l}</span></div>`).join('');
    return d;
  } catch (e) { toast(e.message); }
}
function showAdminTab() {
  root.querySelectorAll('[data-tab]').forEach(b => b.classList.toggle('active', b.dataset.tab === adminTab));
  loadOverview();
  if (adminTab === 'users') adminUsersTab(); else if (adminTab === 'invites') adminInvitesTab(); else adminSettingsTab();
}

// --- users
function adminUserRow(u) {
  const self = u.id === me.id, isAdmin = u.role === 'admin';
  return `<div class="urow" data-uid="${esc(u.id)}">${avatar(u, 'sm')}<div class="info"><b>${nameHtml(u)}</b>${isAdmin ? '<span class="pill">Admin</span>' : ''}${u.banned ? '<span class="pill danger">Banned</span>' : ''}<div class="row-sub">@${esc(u.username)} · ${esc(u.email)} · joined ${dshort(u.created)}</div>${u.banned && u.ban_reason ? `<div class="row-sub">Reason: ${esc(u.ban_reason)}</div>` : ''}</div><div class="actions"><button class="btn sm secondary" data-act="verify">${u.verified ? 'Remove blue tick' : 'Give blue tick'}</button>${!self && !isAdmin ? `<button class="btn sm ${u.banned ? 'secondary' : 'danger'}" data-act="ban">${u.banned ? 'Unban' : 'Ban'}</button>` : ''}${!self ? `<button class="btn sm outline" data-act="role">${isAdmin ? 'Remove admin' : 'Make admin'}</button>` : ''}${!self && !isAdmin ? '<button class="btn sm danger" data-act="delete">Delete</button>' : ''}</div></div>`;
}
function adminUsersTab() {
  $('#adminBody').innerHTML = `<div class="card widget"><input class="search" id="userSearch" placeholder="Search by name, username or email…" style="margin-bottom:6px"><div id="userList"><p class="muted small">Loading…</p></div></div>`;
  const list = $('#userList');
  const load = async (q = '') => {
    try { adminUsersList = (await api('/admin/users?q=' + encodeURIComponent(q))).users; paint(); }
    catch (e) { list.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
  };
  const paint = () => { list.innerHTML = adminUsersList.length ? adminUsersList.map(adminUserRow).join('') : '<p class="muted small">No users found.</p>'; };
  let t; $('#userSearch').oninput = e => { clearTimeout(t); t = setTimeout(() => load(e.target.value.trim()), 250); };
  list.onclick = async e => {
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const u = adminUsersList.find(x => x.id === btn.closest('[data-uid]').dataset.uid);
    if (!u) return;
    const act = btn.dataset.act;
    try {
      if (act === 'delete') {
        if (!confirm(`Permanently delete @${u.username} and ALL their posts and comments? This cannot be undone.`)) return;
        await api('/admin/users/' + u.id, { method: 'DELETE' });
        adminUsersList = adminUsersList.filter(x => x.id !== u.id); paint(); loadOverview(); toast('User deleted.'); return;
      }
      let body;
      if (act === 'verify') body = { verified: !u.verified };
      else if (act === 'ban') {
        if (u.banned) body = { banned: false };
        else {
          const reason = prompt(`Ban @${u.username}?\nOptional reason (shown to them when they try to log in):`, '');
          if (reason === null) return;
          body = { banned: true, ban_reason: reason.trim() };
        }
      } else if (act === 'role') {
        const to = u.role === 'admin' ? 'user' : 'admin';
        if (!confirm(to === 'admin' ? `Give @${u.username} full admin rights?` : `Remove admin rights from @${u.username}?`)) return;
        body = { role: to };
      }
      const d = await api('/admin/users/' + u.id, { method: 'PATCH', body });
      adminUsersList = adminUsersList.map(x => x.id === u.id ? d.user : x); paint(); loadOverview();
      toast(act === 'verify' ? (d.user.verified ? 'Blue tick given.' : 'Blue tick removed.') : act === 'ban' ? (d.user.banned ? 'User banned.' : 'User unbanned.') : 'Role updated.');
    } catch (ex) { toast(ex.message); }
  };
  load();
}

// --- invites
function inviteStatus(i) {
  if (i.expires && i.expires < Date.now()) return 'Expired';
  if (i.uses >= i.max_uses) return 'Used up';
  return 'Active';
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied.'); }
  catch { prompt('Copy this:', text); }
}
function adminInvitesTab() {
  $('#adminBody').innerHTML = `<div class="card widget"><h3 class="section-title">Create invite codes</h3><form id="inviteForm"><div class="form-row"><div class="field"><label>Note (who is it for?)</label><input id="invNote" maxlength="80" placeholder="e.g. Ali"></div><div class="field"><label>How many codes</label><input id="invCount" type="number" min="1" max="20" value="1"></div><div class="field"><label>Uses per code</label><input id="invUses" type="number" min="1" max="100" value="1"></div><div class="field"><label>Expires in (days, 0 = never)</label><input id="invDays" type="number" min="0" max="365" value="0"></div><button class="btn primary" id="invCreate">Generate</button></div></form><div id="newCodes"></div></div><div class="card widget"><h3 class="section-title">All invite codes</h3><div id="inviteList"><p class="muted small">Loading…</p></div></div>`;
  const list = $('#inviteList');
  const paint = () => {
    list.innerHTML = adminInvitesList.length ? adminInvitesList.map(i => { const st = inviteStatus(i); return `<div class="urow" data-code="${esc(i.code)}"><div class="info"><span class="code">${esc(i.display)}</span> <span class="pill ${st === 'Active' ? '' : 'danger'}">${st}</span><div class="row-sub">${i.note ? esc(i.note) + ' · ' : ''}used ${i.uses}/${i.max_uses}${i.expires ? ' · expires ' + dshort(i.expires) : ''}</div></div><div class="actions"><button class="btn sm secondary" data-act="copy">Copy</button><button class="btn sm danger" data-act="del">Delete</button></div></div>`; }).join('') : '<p class="muted small">No invite codes yet.</p>';
  };
  const load = async () => { try { adminInvitesList = (await api('/admin/invites')).invites; paint(); } catch (e) { list.innerHTML = `<p class="error">${esc(e.message)}</p>`; } };
  $('#inviteForm').onsubmit = async e => {
    e.preventDefault(); $('#invCreate').disabled = true;
    try {
      const d = await api('/admin/invites', { method: 'POST', body: { note: $('#invNote').value.trim(), count: +$('#invCount').value, max_uses: +$('#invUses').value, expires_days: +$('#invDays').value } });
      $('#newCodes').innerHTML = `<div class="notice">New code${d.codes.length > 1 ? 's' : ''} — send ${d.codes.length > 1 ? 'them' : 'it'} to your friends:<div class="codes-box">${d.codes.map(c => `<span class="code">${esc(c)}</span>`).join('')}</div><button class="btn sm secondary" id="copyAll" style="margin-top:10px">Copy all</button></div>`;
      $('#copyAll').onclick = () => copyText(d.codes.join('\n'));
      $('#invNote').value = ''; load(); loadOverview();
    } catch (ex) { toast(ex.message); }
    $('#invCreate').disabled = false;
  };
  list.onclick = async e => {
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const i = adminInvitesList.find(x => x.code === btn.closest('[data-code]').dataset.code);
    if (!i) return;
    if (btn.dataset.act === 'copy') return copyText(i.display);
    if (!confirm(`Delete invite code ${i.display}?`)) return;
    try { await api('/admin/invites/' + i.code, { method: 'DELETE' }); adminInvitesList = adminInvitesList.filter(x => x.code !== i.code); paint(); }
    catch (ex) { toast(ex.message); }
  };
  load();
}

// --- settings
async function adminSettingsTab() {
  $('#adminBody').innerHTML = '<div class="card widget"><p class="muted small">Loading…</p></div>';
  const d = await loadOverview();
  if (!d) return;
  $('#adminBody').innerHTML = `<div class="card widget"><h3 class="section-title">Community limits</h3><form id="setForm"><div class="field"><label>Maximum number of members</label><input id="setMax" type="number" min="1" max="100000" value="${d.settings.max_users}" required></div><label class="checkbox"><input type="checkbox" id="setOpen" ${d.settings.signups_open ? 'checked' : ''}> Registration is open (people with a valid invite code can sign up)</label><button class="btn primary" id="setSave">Save</button></form></div>`;
  $('#setForm').onsubmit = async e => {
    e.preventDefault(); $('#setSave').disabled = true;
    try { await api('/admin/settings', { method: 'PATCH', body: { max_users: +$('#setMax').value, signups_open: $('#setOpen').checked } }); toast('Settings saved.'); loadOverview(); }
    catch (ex) { toast(ex.message); }
    $('#setSave').disabled = false;
  };
}

// ------------------------------------------------------------ boot
$('#brandHome').onclick = () => { if (!me) return; if (location.hash === '#/' || !location.hash) route(); else location.hash = '#/'; };
$('#topProfile').onclick = () => { if (me) location.hash = '#/u/' + me.id; };
$('#settingsOpen').onclick = () => { if (me) openSettings(); };
$('#logoutBtn').onclick = async () => {
  if (!confirm('Log out of Lifeinvader?')) return;
  try { await api('/logout', { method: 'POST' }); } catch {}
  me = null; clearPending(); closeModal(); location.hash = ''; showAuth('login');
};
(async () => {
  setTheme();
  try {
    const [m, c] = await Promise.all([api('/me'), api('/config')]);
    me = m.user; needsSetup = c.needsSetup;
  } catch (e) {
    root.innerHTML = `<section class="auth-screen"><div class="card auth-card"><h1>Can't reach the server</h1><p class="sub">${esc(e.message)}</p><button class="btn primary" id="retryBoot">Try again</button></div></section>`;
    $('#retryBoot').onclick = () => location.reload();
    return;
  }
  route();
})();
})();
