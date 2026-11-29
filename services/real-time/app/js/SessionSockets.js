import metrics from '@overleaf/metrics'
import OError from '@overleaf/o-error'
import { EventEmitter } from 'node:events'
import Errors from './Errors.js'

const { MissingSessionError } = Errors

export default function (io, sessionStore, cookieParser, cookieName) {
  const missingSessionError = new MissingSessionError()

  const sessionSockets = new EventEmitter()
  function next(error, socket, session) {
    sessionSockets.emit('connection', error, socket, session)
  }

  io.on('connection', function (socket) {
    const req = socket.handshake
    cookieParser(req, {}, function () {
      const sessionId = req.signedCookies && req.signedCookies[cookieName]
      if (!sessionId) {
        metrics.inc('session.cookie', 1, {
          // the cookie-parser middleware sets the signed cookie to false if the
          // signature is invalid, so we can use this to detect bad signatures
          status: sessionId === false ? 'bad-signature' : 'none',
        })
        return next(missingSessionError, socket)
      }
      sessionStore.get(sessionId, function (error, session) {
        if (error) {
          metrics.inc('session.cookie', 1, { status: 'error' })
          OError.tag(error, 'error getting session from sessionStore', {
            sessionId,
          })
          return next(error, socket)
        }
        if (!session) {
          metrics.inc('session.cookie', 1, { status: 'missing' })
          return next(missingSessionError, socket)
        }
        if (session.oidc) {
          // Cookie expiry alone cannot terminate an already-open editor socket.
          // Refresh happens on the web service; real-time only reads session
          // metadata and must never receive or refresh OAuth tokens.
          if (!(session.oidc.accessExpiresAt > Date.now())) {
            socket.disconnect()
            return next(missingSessionError, socket)
          }
          let timer
          let disconnected = false
          const schedule = current => {
            if (disconnected) return
            timer = setTimeout(
              () => {
                sessionStore.get(sessionId, (err, latest) => {
                  if (
                    err ||
                    !latest?.oidc ||
                    !(latest.oidc.accessExpiresAt > Date.now())
                  ) {
                    return socket.disconnect()
                  }
                  schedule(latest)
                })
              },
              Math.max(
                1,
                Math.min(15_000, current.oidc.accessExpiresAt - Date.now())
              )
            )
            timer.unref?.()
          }
          socket.once('disconnect', () => {
            disconnected = true
            clearTimeout(timer)
          })
          schedule(session)
        }
        metrics.inc('session.cookie', 1, { status: 'signed' })
        next(null, socket, session)
      })
    })
  })

  return sessionSockets
}
