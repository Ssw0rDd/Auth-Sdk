// page.ts imports './auth.js' and does not care which file this re-exports.
// Switch to the fetch-only version by changing this one line to './auth-fetch.js'.
export * from './auth-client.js'
