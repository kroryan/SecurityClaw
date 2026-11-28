import { execSync } from 'node:child_process'
import { realpathSync } from 'node:fs'

// A fixed command string (no interpolated input) through the shell, because
// on Windows npm is a .cmd shim that Node cannot spawn directly.
const output = execSync('npm ls three --parseable --all', { encoding: 'utf8' })
const installations = [...new Set(
  output
    .split(/\r?\n/)
    .filter((line) => /node_modules[\\/]three$/.test(line.trim()))
    .map((line) => realpathSync(line.trim())),
)]

if (installations.length !== 1) {
  throw new Error(`Expected one Three.js installation, found ${installations.length}: ${installations.join(', ')}`)
}

console.log(`Three.js resolved once: ${installations[0]}`)
