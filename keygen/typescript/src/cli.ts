#!/usr/bin/env node
import { Command } from "commander";
import { generateRSAKeyPair, generateECKeyPair, saveKeys } from "./index";

const program = new Command();

program
  .name("Encderypto-keygen")
  .description("Generate RSA or EC key pairs")
  .requiredOption(
    "--algorithm <type>",
    "Algorithm: RSA or EC",
  )
  .option("--key-size <size>", "RSA key size (2048 or 4096)", "2048")
  .option("--curve <curve>", "EC curve (P-256, P-384, P-521)", "P-256")
  .option("--out <directory>", "Output directory", "./keys")
  .action((opts) => {
    const algorithm = opts.algorithm.toUpperCase();
    const outDir = opts.out;

    if (algorithm === "RSA") {
      const keySize = parseInt(opts.keySize, 10) as 2048 | 4096;
      console.log(`Generating RSA-${keySize} key pair...`);
      const keyPair = generateRSAKeyPair({ keySize });
      saveKeys(outDir, keyPair, "rsa");
      console.log(`Done. Keys saved to ${outDir}/`);
    } else if (algorithm === "EC") {
      const curve = opts.curve as "P-256" | "P-384" | "P-521";
      console.log(`Generating EC (${curve}) key pair...`);
      const keyPair = generateECKeyPair({ curve });
      saveKeys(outDir, keyPair, "ec");
      console.log(`Done. Keys saved to ${outDir}/`);
    } else {
      console.error(`Unknown algorithm: ${algorithm}. Use RSA or EC.`);
      process.exit(1);
    }
  });

program.parse();
