// This same-origin heartbeat returns only an expiry timestamp. OAuth tokens
// never enter browser storage or JavaScript. It also keeps idle editor sockets
// usable while a tab is open; sleeping tabs renew on the next HTTP request.
;(function () {
  let timer
  let running = false
  async function renew() {
    if (running) return
    running = true
    clearTimeout(timer)
    let delay = 15_000
    try {
      const response = await fetch('/login/oidc/session', {
        credentials: 'same-origin',
        cache: 'no-store',
      })
      if (response.status === 401) {
        // Do not reload an editor with unsaved changes. Existing disconnected
        // editor UI can offer reauthentication; navigation will visit /login.
        delay = null
        return
      }
      if (response.ok) {
        const { expiresAt } = await response.json()
        delay = Math.max(
          1000,
          Math.min(15_000, expiresAt - Date.now() - 30_000)
        )
      }
    } catch (_) {
      // Connectivity failures retry; the server never extends expired access.
    } finally {
      running = false
      if (delay !== null) timer = setTimeout(renew, delay)
    }
  }
  window.addEventListener('focus', renew)
  renew()
})()
