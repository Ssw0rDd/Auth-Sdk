import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../docs/openapi/bff.yaml", import.meta.url));
const destination = fileURLToPath(new URL("../packages/bff/openapi.yaml", import.meta.url));
const packagePath = fileURLToPath(new URL("../packages/bff/package.json", import.meta.url));
// A Windows checkout with core.autocrlf has CRLF; the package always ships LF,
// byte-identical to the file in git.
const contract = (await readFile(source, "utf8")).replaceAll("\r\n", "\n");
const packageManifest = JSON.parse(await readFile(packagePath, "utf8"));
const declaredVersion = `  version: ${packageManifest.version}`;

if (
  !contract.startsWith("openapi: 3.1.0\n") ||
  !contract.split("\n").slice(0, 12).includes(declaredVersion) ||
  Buffer.byteLength(contract, "utf8") > 512 * 1024
) {
  throw new Error("Refusing to package an invalid SDK-Auth BFF OpenAPI contract");
}

await writeFile(destination, contract, { encoding: "utf8", mode: 0o644 });
