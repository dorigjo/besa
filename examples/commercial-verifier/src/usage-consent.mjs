import { createHash } from "node:crypto";
import { canonicalize } from "@dorigjo/besa";

export function usageConsentTerms({ terms, meter, monthlyLimit, priceId }) {
  if (!terms || typeof terms !== "object" || Array.isArray(terms) ||
      Object.keys(terms).sort().join(",") !== "currency,priceId,unitAmountMinor,version" ||
      terms.version !== 1 || !/^[a-z]{3}$/.test(terms.currency ?? "") ||
      !/^price_[A-Za-z0-9]+$/.test(terms.priceId ?? "") || terms.priceId !== priceId ||
      !Number.isSafeInteger(terms.unitAmountMinor) || terms.unitAmountMinor < 1 ||
      !/^[A-Za-z0-9_]{1,100}$/.test(meter ?? "") ||
      !Number.isSafeInteger(Number(monthlyLimit)) || Number(monthlyLimit) < 1) return undefined;
  const offer = { ...terms, meter, monthlyLimit: Number(monthlyLimit) };
  return { offer, digest: createHash("sha256").update(canonicalize(offer)).digest("hex") };
}
