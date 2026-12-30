// SPDX-License-Identifier: Apache-2.0
// Keep the warning on the verdict line itself so a screenshot retains its scope.
// This formatter receives a verification result only. It never needs a signer.
export function demoResult(label, verdict) {
  const identity = verdict.identity?.strength ?? 'unavailable';
  const time = verdict.time?.strength ?? 'unavailable';
  return `[DEMO ONLY · local training chain] ${label} → ${verdict.result} (identity ${identity}, time ${time})`;
}
