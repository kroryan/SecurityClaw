import axios from 'axios'

export const api = axios.create({
  timeout: 120000,
})

// The API requires the operator token. The browser exchanges it once for an
// HttpOnly, SameSite=Strict session cookie, so the token itself never lives in
// JavaScript-readable storage.
async function login(token) {
  const response = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: token.trim() }),
  })
  if (!response.ok) throw new Error('Invalid access token')
}

let loginInFlight = null

export function ensureLogin() {
  if (!loginInFlight) {
    loginInFlight = (async () => {
      const token = window.prompt(
        'SecurityClaw access token\n(printed by `python main.py service` and stored in data/api_token):',
      )
      if (!token) throw new Error('Authentication required')
      await login(token)
    })().finally(() => {
      loginInFlight = null
    })
  }
  return loginInFlight
}

// Accept the token from the URL fragment printed by the service
// (http://127.0.0.1:7799/#token=...). Fragments are never sent to the server,
// and the fragment is removed from the address bar and history immediately.
export async function bootstrapAuth() {
  const match = window.location.hash.match(/(?:^#|&)token=([^&]+)/)
  if (!match) return
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  try {
    await login(decodeURIComponent(match[1]))
  } catch {
    // Fall back to the interactive prompt on the first 401.
  }
}

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config
    const isAuthCall = String(config?.url || '').startsWith('/api/auth/')
    if (error.response?.status === 401 && config && !config.__authRetried && !isAuthCall) {
      config.__authRetried = true
      await ensureLogin()
      return api(config)
    }
    return Promise.reject(error)
  },
)

export async function streamChat({ message, conversationId, onEvent }) {
  const send = () => fetch('/api/chat/stream', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ message, conversation_id: conversationId }),
  })
  let response = await send()
  if (response.status === 401) {
    await ensureLogin()
    response = await send()
  }

  if (!response.ok || !response.body) {
    throw new Error(`Chat stream failed (${response.status})`)
  }

  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''

  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })

    let splitIndex
    while ((splitIndex = buffer.indexOf('\n\n')) !== -1) {
      const chunk = buffer.slice(0, splitIndex)
      buffer = buffer.slice(splitIndex + 2)
      const lines = chunk.split('\n')
      let event = 'message'
      let data = ''
      for (const line of lines) {
        if (line.startsWith('event: ')) event = line.slice(7)
        if (line.startsWith('data: ')) data += line.slice(6)
      }
      if (data) {
        onEvent?.(event, JSON.parse(data))
      }
    }
  }
}
