// Reads the outcomes.json of one cargo-mutants run and fails when fewer than
// MIN_CAUGHT_PERCENT of the mutants that were tested got caught.
//   node scripts/mutants-gate.mjs <outcomes.json> [min-percent]
// Unviable mutants (they do not compile) are left out. A timeout counts as not
// caught, so a mutant that only hangs the suite cannot hide a missing check.
import { readFileSync } from 'node:fs'

const [path, minArg] = process.argv.slice(2)
if (path === undefined) {
  console.error('usage: node scripts/mutants-gate.mjs <outcomes.json> [min-percent]')
  process.exit(2)
}
const min = Number(minArg ?? '80')
const outcomes = JSON.parse(readFileSync(path, 'utf8'))
const caught = outcomes.caught ?? 0
const missed = outcomes.missed ?? 0
const timeout = outcomes.timeout ?? 0
const tested = caught + missed + timeout
if (tested === 0) {
  console.error('no mutant was tested: the --re filter matched nothing, or the build failed')
  process.exit(1)
}
const percent = (100 * caught) / tested
console.log(`caught ${caught} of ${tested} (${percent.toFixed(1)}%), missed ${missed}, timeout ${timeout}, unviable ${outcomes.unviable ?? 0}; minimum ${min}%`)
for (const entry of outcomes.outcomes ?? []) {
  if (entry.summary === 'MissedMutant' || entry.summary === 'Timeout') {
    console.log(`${entry.summary}: ${entry.scenario?.Mutant?.name ?? '?'}`)
  }
}
if (percent < min) {
  console.error(`below the ${min}% gate`)
  process.exit(1)
}
