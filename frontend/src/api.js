// Petit client HTTP pour l'API Hermès (même origine).
//
// - credentials: 'same-origin' → le cookie de session HttpOnly part tout seul.
// - Pour toute écriture (POST/PUT/DELETE) on joint le jeton anti-CSRF dans
//   l'en-tête X-CSRF-Token (récupéré via GET /auth/csrf, lié à la session).
// - On ne stocke JAMAIS de données utilisateur côté JS : le serveur fait foi.

let _csrf = null

export function resetCsrf() {
  _csrf = null
}

async function csrfToken() {
  if (_csrf) return _csrf
  const res = await fetch('/auth/csrf', { credentials: 'same-origin' })
  if (res.ok) _csrf = (await res.json()).csrf_token
  return _csrf
}

export async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin' }
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json'
    opts.body = JSON.stringify(body)
  }
  if (!['GET', 'HEAD'].includes(method.toUpperCase())) {
    const t = await csrfToken()
    if (t) opts.headers['X-CSRF-Token'] = t
  }
  const res = await fetch(path, opts)
  let data = null
  try {
    data = await res.json()
  } catch {
    /* réponse sans corps JSON */
  }
  if (!res.ok) {
    const err = new Error((data && data.detail) || `Erreur ${res.status}`)
    err.status = res.status
    err.data = data
    throw err
  }
  return data
}

// Upload d'un fichier (avatar / pièce jointe) : multipart, pas de JSON.
export async function upload(file) {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch('/upload', { method: 'POST', body: form, credentials: 'same-origin' })
  let data = null
  try {
    data = await res.json()
  } catch {
    /* vide */
  }
  if (!res.ok) {
    const err = new Error((data && data.detail) || `Erreur ${res.status}`)
    err.status = res.status
    throw err
  }
  return data
}
