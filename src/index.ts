import { resolve } from 'path'
import { loadConfig } from './config.js'
import { setLogLevel, log } from './logger.js'
import { initOAuth } from './oauth.js'
import { startProxy } from './proxy.js'

const configArg = process.argv[2]
const configPath = resolve(configArg || 'config.yaml')

try {
  const config = loadConfig(configPath)
  setLogLevel(config.logging.level)

  log('info', 'CC Gateway starting...')

  // Initialize OAuth — uses existing access token if valid, only refreshes when expired.
  // Pass the config path so rotated refresh tokens get persisted back.
  await initOAuth(config.oauth, configPath)

  startProxy(config)
} catch (err) {
  console.error(`Fatal: ${err instanceof Error ? err.message : err}`)
  process.exit(1)
}
