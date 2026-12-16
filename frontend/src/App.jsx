import React, { useEffect, useState } from 'react'
import { api, upload, resetCsrf } from './api.js'

export default function App() {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const [tab, setTab] = useState('dash')

  async function loadMe() {
    try {
      const d = await api('GET', '/auth/me')
      setUser(d.user)
    } catch {
      setUser(null)
    } finally {
      setLoading(false)
    }
  }
  useEffect(() => {
    loadMe()
  }, [])

  async function logout() {
    try {
      await api('POST', '/auth/logout')
    } catch {
      /* ignore */
    }
    resetCsrf()
    setUser(null)
    setTab('dash')
  }

  if (loading) return <div className="foot">Chargement…</div>
  if (!user) return <AuthView onAuth={(u) => { resetCsrf(); setUser(u); }} />

  const tabs = [
    ['dash', 'Tableau de bord'],
    ['notes', 'Mes notes'],
    ['wall', 'Mur partagé'],
    ['search', 'Recherche'],
    ['profile', 'Profil'],
    ['security', 'Sécurité'],
  ]
  if (user.role === 'admin') tabs.push(['admin', 'Administration'])

  return (
    <>
      <div className="topbar">
        <div className="brand">
          <div className="logo">H</div>
          <div>
            <h1>Hermès</h1>
            <span>console sécurisée</span>
          </div>
        </div>
        <div className="session">
          <span>{user.display_name}</span>
          <span className={'badge ' + (user.role === 'admin' ? 'admin' : 'user')}>{user.role}</span>
          <button className="ghost" onClick={logout}>Se déconnecter</button>
        </div>
      </div>

      <div className="wrap">
        <div className="tabs">
          {tabs.map(([k, label]) => (
            <button key={k} className={'tab' + (tab === k ? ' active' : '')} onClick={() => setTab(k)}>
              {label}
            </button>
          ))}
        </div>

        {tab === 'dash' && <Dashboard user={user} />}
        {tab === 'notes' && <NotesPanel />}
        {tab === 'wall' && <WallPanel />}
        {tab === 'search' && <SearchPanel />}
        {tab === 'profile' && <ProfilePanel onChange={loadMe} />}
        {tab === 'security' && <SecurityPanel user={user} onChange={loadMe} />}
        {tab === 'admin' && user.role === 'admin' && <AdminPanel />}
      </div>
      <div className="foot">Hermès · plateforme d'agents IA — projet Sécurité des applications (La Forteresse)</div>
    </>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 01 — Comptes : inscription, connexion (+2FA), déconnexion    */
/* ------------------------------------------------------------------ */
function AuthView({ onAuth }) {
  const [mode, setMode] = useState('login')
  return (
    <div className="hero">
      <div>
        <h2>Entrez dans la forteresse</h2>
        <p className="lede">
          Hermès est une plateforme dont chaque porte est gardée : mots de passe hachés en Argon2id,
          double authentification, sessions durcies, HTTPS et en-têtes de sécurité.
        </p>
        <ul>
          <li>🛡️ Mot de passe <b>haché</b>, jamais stocké en clair</li>
          <li>🛡️ Connexion <b>freinée</b> et message d'erreur unique</li>
          <li>🛡️ Option <b>2FA</b> (code temporaire + codes de secours)</li>
          <li>🛡️ Champ sensible <b>chiffré</b> en base (AES-256-GCM)</li>
        </ul>
      </div>
      <div className="card">
        <div className="row" style={{ marginBottom: 14, gap: 6 }}>
          <button className={'tab' + (mode === 'login' ? ' active' : '')} onClick={() => setMode('login')}>Connexion</button>
          <button className={'tab' + (mode === 'register' ? ' active' : '')} onClick={() => setMode('register')}>Créer un compte</button>
        </div>
        {mode === 'login' ? <LoginForm onAuth={onAuth} /> : <RegisterForm onDone={() => setMode('login')} />}
      </div>
    </div>
  )
}

function LoginForm({ onAuth }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [need2fa, setNeed2fa] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setErr('')
    setBusy(true)
    try {
      const body = { email, password }
      if (need2fa && code) body.code = code
      await api('POST', '/auth/login', body)
      const me = await api('GET', '/auth/me')
      onAuth(me.user)
    } catch (ex) {
      if (/facteur/i.test(ex.message)) {
        setNeed2fa(true)
        setErr('Entrez votre code à deux facteurs.')
      } else {
        setErr(ex.message)
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit}>
      <label>E-mail</label>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="alice@hermes.local" autoComplete="username" />
      <label>Mot de passe</label>
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••••••" autoComplete="current-password" />
      <label hidden={!need2fa}>Code à deux facteurs</label>
      <input hidden={!need2fa} value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" inputMode="numeric" />
      <button className="btn" disabled={busy}>{busy ? '…' : 'Se connecter'}</button>
      {err && <div className="msg err">{err}</div>}
    </form>
  )
}

function RegisterForm({ onDone }) {
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState('')
  const [ok, setOk] = useState('')

  async function submit(e) {
    e.preventDefault()
    setErr('')
    setOk('')
    try {
      await api('POST', '/auth/register', { email, password, display_name: name })
      setOk('Compte créé. Vous pouvez vous connecter.')
      setTimeout(onDone, 900)
    } catch (ex) {
      setErr(ex.message)
    }
  }
  return (
    <form onSubmit={submit}>
      <label>E-mail</label>
      <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <label>Nom affiché</label>
      <input value={name} onChange={(e) => setName(e.target.value)} />
      <label>Mot de passe <span className="pill">(12 caractères minimum)</span></label>
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" />
      <button className="btn">Créer le compte</button>
      {err && <div className="msg err">{err}</div>}
      {ok && <div className="msg ok">{ok}</div>}
    </form>
  )
}

/* ------------------------------------------------------------------ */
/* Tableau de bord : état des défenses en direct                       */
/* ------------------------------------------------------------------ */
function Dashboard({ user }) {
  const items = [
    ['var(--green)', 'HTTPS + HSTS', 'TLS via Caddy, redirection et HSTS'],
    ['var(--gold)', 'Mot de passe Argon2id', 'haché, lent et salé — jamais en clair'],
    ['var(--blue)', 'Session durcie', 'cookie HttpOnly · Secure · SameSite'],
    ['var(--purple)', '2FA TOTP', user.totp_enabled ? 'activée sur ce compte' : 'disponible (onglet Sécurité)'],
    ['var(--green)', 'Anti-CSRF', 'jeton par session sur chaque écriture'],
    ['var(--red)', 'Rôle vérifié serveur', `le vôtre : ${user.role}`],
    ['var(--gold)', 'Champ chiffré AES-256-GCM', user.phone_masked ? `téléphone : ${user.phone_masked}` : 'téléphone non renseigné'],
    ['var(--blue)', 'En-têtes de sécurité', 'CSP, nosniff, X-Frame-Options…'],
  ]
  return (
    <div className="card">
      <div className="brique">Les défenses à l'œuvre</div>
      <h2>Bonjour {user.display_name}</h2>
      <p className="hint">Chaque case correspond à un rempart mis en place et vérifié dans Hermès.</p>
      <div className="status-grid">
        {items.map(([c, t, d], i) => (
          <div className="status" key={i}>
            <div className="t"><span className="dot" style={{ background: c }} />{t}</div>
            <div className="d">{d}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 03 — Ressource à soi (notes) : créer, lire, modifier, SUPPRIMER */
/* ------------------------------------------------------------------ */
function NotesPanel() {
  const [notes, setNotes] = useState([])
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [editId, setEditId] = useState(null)
  const [err, setErr] = useState('')

  async function load() {
    try {
      const d = await api('GET', '/notes')
      setNotes(d.notes)
    } catch (ex) {
      setErr(ex.message)
    }
  }
  useEffect(() => { load() }, [])

  async function save(e) {
    e.preventDefault()
    setErr('')
    try {
      if (editId) await api('PUT', `/notes/${editId}`, { title, body })
      else await api('POST', '/notes', { title, body })
      setTitle(''); setBody(''); setEditId(null)
      load()
    } catch (ex) {
      setErr(ex.message)
    }
  }
  async function remove(id) {
    if (!window.confirm('Supprimer cette note ?')) return
    try {
      await api('DELETE', `/notes/${id}`)
      load()
    } catch (ex) {
      setErr(ex.message)
    }
  }
  function edit(n) {
    setEditId(n.id); setTitle(n.title); setBody(n.body)
  }

  return (
    <div className="grid2">
      <div className="card">
        <div className="brique">Ressource à soi · CRUD complet</div>
        <h2>{editId ? 'Modifier la note' : 'Nouvelle note'}</h2>
        <p className="hint">Privée : seul le propriétaire la lit. L'écriture exige le jeton CSRF ; la propriété est vérifiée côté serveur.</p>
        <form onSubmit={save}>
          <label>Titre</label>
          <input value={title} onChange={(e) => setTitle(e.target.value)} required />
          <label>Contenu</label>
          <textarea value={body} onChange={(e) => setBody(e.target.value)} />
          <div className="row">
            <button className="btn">{editId ? 'Enregistrer' : 'Créer'}</button>
            {editId && <button type="button" className="ghost" style={{ marginTop: 14 }} onClick={() => { setEditId(null); setTitle(''); setBody('') }}>Annuler</button>}
          </div>
          {err && <div className="msg err">{err}</div>}
        </form>
      </div>
      <div className="card">
        <h2>Mes notes</h2>
        {notes.length === 0 && <p className="hint">Aucune note pour l'instant.</p>}
        {notes.map((n) => (
          <div className="item" key={n.id}>
            <div className="top">
              <b>{n.title}</b>
              <div className="row">
                <button className="ghost" onClick={() => edit(n)}>Modifier</button>
                <button className="ghost danger" onClick={() => remove(n.id)}>Supprimer</button>
              </div>
            </div>
            {n.body && <div className="body">{n.body}</div>}
          </div>
        ))}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 04 — Texte partagé (mur) : écrit par un, lu par les autres   */
/* ------------------------------------------------------------------ */
function WallPanel() {
  const [messages, setMessages] = useState([])
  const [body, setBody] = useState('')
  const [err, setErr] = useState('')

  async function load() {
    try {
      const d = await api('GET', '/messages')
      setMessages(d.messages)
    } catch (ex) { setErr(ex.message) }
  }
  useEffect(() => { load() }, [])

  async function post(e) {
    e.preventDefault()
    setErr('')
    if (!body.trim()) return
    try {
      await api('POST', '/messages', { body })
      setBody('')
      load()
    } catch (ex) { setErr(ex.message) }
  }

  return (
    <div className="card">
      <div className="brique">Texte partagé · lu par tous</div>
      <h2>Mur de la forteresse</h2>
      <p className="hint">Un message écrit par un utilisateur, lisible par tous les membres connectés. Affiché en texte (jamais interprété en HTML).</p>
      <form onSubmit={post}>
        <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder="Votre message au mur…" maxLength={500} />
        <button className="btn">Publier</button>
        {err && <div className="msg err">{err}</div>}
      </form>
      <div style={{ marginTop: 18 }}>
        {messages.length === 0 && <p className="hint">Le mur est vide.</p>}
        {messages.map((m) => (
          <div className="item" key={m.id}>
            <div className="top">
              <b>{m.author}</b>
              <span className="meta">{new Date(m.created_at).toLocaleString('fr-FR')}</span>
            </div>
            <div className="body">{m.body}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 05 — Recherche : un filtre qui interroge la base             */
/* ------------------------------------------------------------------ */
function SearchPanel() {
  const [q, setQ] = useState('')
  const [results, setResults] = useState([])
  const [done, setDone] = useState(false)
  const [err, setErr] = useState('')

  async function run(e) {
    e.preventDefault()
    setErr('')
    try {
      const d = await api('GET', `/api/search?q=${encodeURIComponent(q)}`)
      setResults(d.results)
      setDone(true)
    } catch (ex) { setErr(ex.message) }
  }
  return (
    <div className="card">
      <div className="brique">Recherche · filtre base</div>
      <h2>Rechercher un membre</h2>
      <p className="hint">Requête paramétrée : un <code>' OR '1'='1</code> est traité comme un simple texte, pas comme du SQL.</p>
      <form onSubmit={run}>
        <div className="row">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="nom (ex. ali)" />
          <button className="btn" style={{ marginTop: 0 }}>Chercher</button>
        </div>
        {err && <div className="msg err">{err}</div>}
      </form>
      <div style={{ marginTop: 16 }}>
        {done && results.length === 0 && <p className="hint">Aucun résultat.</p>}
        {results.map((u) => (
          <div className="item" key={u.id}>
            <div className="top"><b>{u.display_name}</b><span className="meta">{u.email}</span></div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 08 (champ chiffré) + Brique 06 (upload)                      */
/* ------------------------------------------------------------------ */
function ProfilePanel({ onChange }) {
  const [phone, setPhone] = useState('')
  const [revealed, setRevealed] = useState(null)
  const [err, setErr] = useState('')
  const [ok, setOk] = useState('')
  const [file, setFile] = useState(null)
  const [uploaded, setUploaded] = useState(null)
  const [uerr, setUerr] = useState('')

  async function save(e) {
    e.preventDefault()
    setErr(''); setOk(''); setRevealed(null)
    try {
      await api('PUT', '/auth/profile', { phone })
      setOk('Téléphone chiffré (AES-256-GCM) et enregistré.')
      setPhone('')
      onChange && onChange()
    } catch (ex) { setErr(ex.message) }
  }
  async function reveal() {
    setErr('')
    try {
      const d = await api('GET', '/auth/profile')
      setRevealed(d.phone || '(non renseigné)')
    } catch (ex) { setErr(ex.message) }
  }
  async function doUpload(e) {
    e.preventDefault()
    setUerr(''); setUploaded(null)
    if (!file) return
    try {
      const d = await upload(file)
      setUploaded(d)
    } catch (ex) { setUerr(ex.message) }
  }

  return (
    <div className="grid2">
      <div className="card">
        <div className="brique">Champ sensible · chiffré au repos</div>
        <h2>Téléphone (AES-256-GCM)</h2>
        <p className="hint">Stocké <b>chiffré</b> en base ; la clé est hors du code (variable d'environnement). Seul vous pouvez le relire déchiffré.</p>
        <form onSubmit={save}>
          <label>Numéro de téléphone</label>
          <input value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="+33 6 12 34 56 78" />
          <button className="btn">Chiffrer et enregistrer</button>
          {err && <div className="msg err">{err}</div>}
          {ok && <div className="msg ok">{ok}</div>}
        </form>
        <div style={{ marginTop: 14 }}>
          <button className="ghost" onClick={reveal}>Afficher mon numéro (déchiffré)</button>
          {revealed && <div className="msg ok" style={{ marginTop: 10 }}>{revealed}</div>}
        </div>
      </div>
      <div className="card">
        <div className="brique">Upload · pièce jointe</div>
        <h2>Envoyer un fichier</h2>
        <p className="hint">Liste blanche JPEG/PNG vérifiée par le <b>contenu</b> (magic bytes), renommé, servi en pièce jointe. Un script renommé en .jpg est refusé.</p>
        <form onSubmit={doUpload}>
          <input type="file" onChange={(e) => setFile(e.target.files[0])} />
          <button className="btn">Téléverser</button>
          {uerr && <div className="msg err">{uerr}</div>}
          {uploaded && (
            <div className="msg ok" style={{ marginTop: 10 }}>
              Accepté : {uploaded.stored_name || uploaded.id}. <a href={uploaded.url} target="_blank" rel="noreferrer">Télécharger</a>
            </div>
          )}
        </form>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* 2FA TOTP                                                             */
/* ------------------------------------------------------------------ */
function SecurityPanel({ user, onChange }) {
  const [setup, setSetup] = useState(null)
  const [code, setCode] = useState('')
  const [err, setErr] = useState('')
  const [ok, setOk] = useState('')

  async function start() {
    setErr(''); setOk('')
    try {
      const d = await api('POST', '/auth/2fa/setup')
      setSetup(d)
    } catch (ex) { setErr(ex.message) }
  }
  async function confirm(e) {
    e.preventDefault()
    setErr('')
    try {
      await api('POST', '/auth/2fa/confirm', { code })
      setOk('2FA activée.')
      setSetup(null); setCode('')
      onChange && onChange()
    } catch (ex) { setErr(ex.message) }
  }
  async function disable() {
    setErr(''); setOk('')
    try {
      await api('POST', '/auth/2fa/disable')
      setOk('2FA désactivée.')
      onChange && onChange()
    } catch (ex) { setErr(ex.message) }
  }

  return (
    <div className="card">
      <div className="brique">Double authentification</div>
      <h2>Sécurité du compte</h2>
      {user.totp_enabled ? (
        <>
          <p className="hint">La 2FA est <b>active</b> : le mot de passe seul ne suffit plus pour se connecter.</p>
          <button className="ghost danger" onClick={disable}>Désactiver la 2FA</button>
        </>
      ) : (
        <>
          <p className="hint">Activez un second facteur (TOTP) : un code temporaire en plus du mot de passe.</p>
          {!setup && <button className="btn" onClick={start}>Activer la 2FA</button>}
          {setup && (
            <div>
              <p className="hint" style={{ marginTop: 14 }}>1. Scannez ce QR dans votre application d'authentification :</p>
              <div className="qr"><img src={`/auth/2fa/qr.png?t=${Date.now()}`} alt="QR 2FA" /></div>
              <p className="hint" style={{ marginTop: 14 }}>2. Notez vos <b>codes de secours</b> (affichés une seule fois) :</p>
              <div className="codes">{setup.backup_codes.map((c) => <code key={c}>{c}</code>)}</div>
              <form onSubmit={confirm}>
                <label>3. Entrez un code de l'application pour confirmer</label>
                <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="123456" inputMode="numeric" />
                <button className="btn">Confirmer</button>
              </form>
            </div>
          )}
        </>
      )}
      {err && <div className="msg err">{err}</div>}
      {ok && <div className="msg ok">{ok}</div>}
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* Brique 02 — Deux rôles : page admin réservée                        */
/* ------------------------------------------------------------------ */
function AdminPanel() {
  const [users, setUsers] = useState([])
  const [err, setErr] = useState('')
  useEffect(() => {
    api('GET', '/admin/users').then((d) => setUsers(d.users)).catch((ex) => setErr(ex.message))
  }, [])
  return (
    <div className="card">
      <div className="brique">Deux rôles · page réservée</div>
      <h2>Administration</h2>
      <p className="hint">Accessible seulement au rôle <b>admin</b> — vérifié côté serveur (un utilisateur normal reçoit 403).</p>
      {err && <div className="msg err">{err}</div>}
      {users.map((u) => (
        <div className="item" key={u.id}>
          <div className="top"><b>{u.display_name}</b><span className="meta">{u.email}</span></div>
        </div>
      ))}
    </div>
  )
}
