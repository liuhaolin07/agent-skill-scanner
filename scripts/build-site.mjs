import { copyFile, cp, mkdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const output = resolve(process.argv[2] ?? "_site");

await mkdir(join(output, "rules"), { recursive: true });
await cp(join(root, "public"), output, { recursive: true });
await copyFile(join(root, "src", "scanner.js"), join(output, "scanner.js"));
await copyFile(join(root, "rules", "rules.js"), join(output, "rules", "rules.js"));
