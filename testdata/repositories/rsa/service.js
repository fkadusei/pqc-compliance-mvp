import { generateKeyPairSync as makePair } from "node:crypto";

export function generateRSAKey() {
  return makePair(
    "rsa",
    { modulusLength: 2048 }
  );
}
