import { request as httpsRequest } from 'https'
import { readFileSync, writeFileSync } from 'fs'
import { log } from './logger.js'
import { getProxyAgent } from './proxy-agent.js'

const TOKEN_URL = 'https://platform.claude.com/v1/oauth/token'
const CLIENT_ID = '9d1c250a-e61b-44d9-88ed-5944d1962f5e'
const DEFAULT_SCOPES = [
  'user:inference',
  'user:profile',
  'user:sessions:claude_code',
  'user:mcp_servers',
  'user:file_upload',
]

type OAuthTokens = {
  accessToken: string
  refreshToken: string
  expiresAt: number
}

let cachedTokens: OAuthTokens | null = null
let configFilePath: string | null = null

/**
 * Persist the current OAuth tokens back to config.yaml.
 *
 * Rewrites the `oauth.refresh_token`, `oauth.access_token`, and `oauth.expires_at`
 * fields in-place using surgical regex replacement so YAML comments and other
 * fields are preserved. Non-fatal on failure — the in-memory cache still works,
 * we just lose durability across restarts.
 */
function persistTokens(tokens: OAuthTokens): void {
  if (!configFilePath) return
  try {
    let raw = readFileSync(configFilePath, 'utf-8')
    const upsert = (key: string, value: string) => {
      const lineRe = new RegExp(`(^\\s*${key}\\s*:).*$`, 'm')
      if (lineRe.test(raw)) {
        raw = raw.replace(lineRe, `$1 ${value}`)
      } else {
        // Insert under the `oauth:` block header
        raw = raw.replace(/(^oauth\s*:\s*$)/m, `$1\n  ${key}: ${value}`)
      }
    }
    upsert('refresh_token', tokens.refreshToken)
    upsert('access_token', tokens.accessToken)
    upsert('expires_at', String(tokens.expiresAt))
    writeFileSync(configFilePath, raw, 'utf-8')
    log('debug', 'Persisted OAuth tokens to config')
  } catch (err) {
    log('warn', `Failed to persist OAuth tokens: ${err instanceof Error ? err.message : err}`)
  }
}

/**
 * Initialize OAuth.
 * If a valid access_token is provided, use it immediately — no network call.
 * Only refresh when the token is expired or about to expire.
 *
 * Pass the config file path so rotated refresh tokens can be persisted back.
 */
export async function initOAuth(
  oauth: {
    access_token?: string
    refresh_token: string
    expires_at?: number
  },
  configPath?: string,
): Promise<void> {
  configFilePath = configPath ?? null
  const now = Date.now()
  const expiresAt = oauth.expires_at ?? 0
  const fiveMinutes = 5 * 60 * 1000

  // Use existing access token if still valid (with 5-min buffer)
  if (oauth.access_token && expiresAt > now + fiveMinutes) {
    cachedTokens = {
      accessToken: oauth.access_token,
      refreshToken: oauth.refresh_token,
      expiresAt,
    }
    const remaining = Math.round((expiresAt - now) / 60_000)
    log('info', `Using existing access token (expires in ${remaining} min)`)
    scheduleRefresh()
    return
  }

  // Token missing or expired — must refresh
  if (oauth.access_token) {
    log('info', 'Access token expired, refreshing...')
  } else {
    log('info', 'No access token provided, refreshing...')
  }

  cachedTokens = await refreshOAuthToken(oauth.refresh_token)
  persistTokens(cachedTokens)
  log('info', `OAuth token acquired, expires at ${new Date(cachedTokens.expiresAt).toISOString()}`)
  scheduleRefresh()
}

function scheduleRefresh() {
  if (!cachedTokens) return

  const msUntilExpiry = cachedTokens.expiresAt - Date.now()
  const refreshIn = Math.max(msUntilExpiry - 5 * 60 * 1000, 10_000)

  setTimeout(runRefresh, refreshIn)
}

async function runRefresh(): Promise<void> {
  if (!cachedTokens) return
  try {
    log('info', 'Auto-refreshing OAuth token...')
    const next = await refreshOAuthToken(cachedTokens.refreshToken)
    cachedTokens = next
    persistTokens(next)
    log('info', `OAuth token refreshed, expires at ${new Date(next.expiresAt).toISOString()}`)
    scheduleRefresh()
  } catch (err) {
    log('error', `OAuth refresh failed: ${err instanceof Error ? err.message : err}. Retrying in 30s...`)
    // Genuine 30-second retry of the refresh call itself — NOT scheduleRefresh,
    // which would wait until the (already expired) next refresh window.
    setTimeout(runRefresh, 30_000)
  }
}

export function getAccessToken(): string | null {
  if (!cachedTokens) return null
  if (Date.now() >= cachedTokens.expiresAt) {
    log('warn', 'OAuth token expired, waiting for refresh...')
    return null
  }
  return cachedTokens.accessToken
}

function refreshOAuthToken(refreshToken: string): Promise<OAuthTokens> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: CLIENT_ID,
      scope: DEFAULT_SCOPES.join(' '),
    })

    const url = new URL(TOKEN_URL)
    const agent = getProxyAgent()
    const req = httpsRequest(
      {
        hostname: url.hostname,
        port: 443,
        path: url.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body)),
        },
        ...(agent && { agent }),
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk) => chunks.push(chunk))
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf-8')
          let data: any
          try {
            data = JSON.parse(raw)
          } catch {
            reject(new Error(`OAuth refresh returned non-JSON (status ${res.statusCode}): ${raw.slice(0, 200)}`))
            return
          }
          if (res.statusCode !== 200) {
            reject(new Error(`OAuth refresh failed (${res.statusCode}): ${JSON.stringify(data)}`))
            return
          }
          if (!data.access_token) {
            reject(new Error(`OAuth refresh returned no access_token: ${JSON.stringify(data)}`))
            return
          }
          resolve({
            accessToken: data.access_token,
            refreshToken: data.refresh_token || refreshToken,
            expiresAt: Date.now() + (data.expires_in || 3600) * 1000,
          })
        })
        res.on('error', reject)
      },
    )
    req.on('error', reject)
    req.write(body)
    req.end()
  })
}
