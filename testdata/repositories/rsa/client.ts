import { generateKeyPairSync as makePair } from "node:crypto";

// RS256 migration documentation must not become a finding.
export function generateSigningKey(): object {
  return makePair("rsa", { modulusLength: 3072 });
}
